<?php
/*
 * Block-list tests (blocklist.inc, ADR-024) against a simulated pfSense: an in-memory configuration
 * (the fake config functions), a simulated packet-filter table that only changes after the "filter
 * reload" has run (optionally late), a recorded list of `pfctl -k` calls, and a real SQLite store.
 * This proves FlowGuard's logic and its safety rules. It does NOT prove what pfSense does with the
 * alias and rules it is given: that is staging T15-T18 (docs/STAGING_PFSENSE.md).
 */
require_once __DIR__ . '/lib.php';
set_include_path(__DIR__ . '/stubs' . PATH_SEPARATOR . get_include_path());
require_once 'pfsense_fake.php';
define('FLOWGUARD_PFCTL', '/bin/echo');
define('FLOWGUARD_FIREWALL_LOCK', sys_get_temp_dir() . '/fg-fwtest-' . getmypid() . '.lock');
require_once '/usr/local/pkg/flowguard.inc';
require_once '/usr/local/pkg/flowguard/storage.inc';
require_once '/usr/local/pkg/flowguard/blocklist.inc';

class Pf {
	public $time = 1700000000.0;
	public $table = null;		/* null = table does not exist */
	public $netTable = null;
	public $applyAt = null;
	public $delay = 0;
	public $reloads = 0;
	public $kills = array();
	public $pfctlMissing = false;
	public $killFail = false;
	public $ifaces = array('wan', 'lan', 'opt1');
	public $protected = array();
	public $writeResult = true;
	public $writes = array();
	public $slept = 0.0;

	public function applyNow() {
		$tabs = array();
		foreach (array('FLOWGUARD_BLOCKLIST', 'FLOWGUARD_BLOCKNETS') as $name) {
			$al = array();
			foreach (config_get_path('aliases/alias', array()) as $a) {
				if ($a['name'] === $name) {
					$al = preg_split('/\s+/', trim($a['address']), -1, PREG_SPLIT_NO_EMPTY);
				}
			}
			$live = false;
			foreach (config_get_path('filter/rule', array()) as $r) {
				$refs = (isset($r['source']['address']) && $r['source']['address'] === $name) || (isset($r['destination']['address']) && $r['destination']['address'] === $name);
				if ($refs && isset($r['descr']) && strpos($r['descr'], 'FlowGuard block list') === 0 && !isset($r['disabled'])) {
					$live = true;
				}
			}
			$tabs[$name] = $live ? $al : null;
		}
		$this->table = $tabs['FLOWGUARD_BLOCKLIST'];
		$this->netTable = $tabs['FLOWGUARD_BLOCKNETS'];
	}
	public function maybeApply() {
		if ($this->applyAt !== null && $this->time >= $this->applyAt) {
			$this->applyAt = null;
			$this->applyNow();
		}
	}
	public function env() {
		$pf = $this;
		return array(
		    'get' => function ($p, $d = null) { return config_get_path($p, $d); },
		    'set' => function ($p, $v) { config_set_path($p, $v); },
		    'del' => function ($p) { config_del_path($p); },
		    'write' => function ($desc) use ($pf) {
			$pf->writes[] = $desc;
			return $pf->writeResult;
		    },
		    'reload' => function () use ($pf) {
			$pf->reloads++;
			$pf->applyAt = $pf->time + $pf->delay;
			$pf->maybeApply();
		    },
		    'pfctl' => function (array $a) use ($pf) {
			if ($pf->pfctlMissing) {
				return null;
			}
			$pf->maybeApply();
			if ($a === array('-t', 'FLOWGUARD_BLOCKLIST', '-T', 'show') || $a === array('-t', 'FLOWGUARD_BLOCKNETS', '-T', 'show')) {
				$tab = $a[1] === 'FLOWGUARD_BLOCKLIST' ? $pf->table : $pf->netTable;
				if ($tab === null) {
					return array(1, 'pfctl: Table does not exist.');
				}
				return array(0, implode("\n", array_map(function ($x) { return '   ' . $x; }, $tab)));
			}
			if ($a[0] === '-k') {
				$pf->kills[] = $a;
				return $pf->killFail ? array(1, 'error') : array(0, '1 states killed.');
			}
			return array(2, 'unsupported');
		    },
		    'sleep' => function ($s) use ($pf) { $pf->time += $s; $pf->slept += $s; },
		    'now' => function () use ($pf) { return $pf->time; },
		    'interfaces' => function () use ($pf) { return $pf->ifaces; },
		    'protected' => function () use ($pf) { return $pf->protected; },
		    'lockfile' => function () { return FLOWGUARD_FIREWALL_LOCK; },
		);
	}
}

function fresh($withAdminConfig = true) {
	$GLOBALS['FAKE']['config'] = array();
	if ($withAdminConfig) {
		$GLOBALS['FAKE']['config'] = array(
		    'aliases' => array('alias' => array(array('name' => 'MyServers', 'type' => 'host', 'address' => '10.0.0.5', 'descr' => 'mine', 'detail' => 'srv'))),
		    'filter' => array('rule' => array(
		        array('tracker' => '1700000000', 'type' => 'pass', 'interface' => 'lan', 'descr' => 'Default allow LAN to any', 'source' => array('network' => 'lan'), 'destination' => array('any' => true)),
		        array('tracker' => '1700000001', 'type' => 'block', 'interface' => 'wan', 'descr' => 'admin rule', 'source' => array('address' => '6.6.6.6'), 'destination' => array('any' => true)),
		    )));
	}
}
function store() {
	static $n = 0;
	$f = sys_get_temp_dir() . '/fgfw_' . getmypid() . '_' . (++$n) . '/flowguard.db';
	return FlowGuardStore::openWriter($f);
}
function admin() {
	return array('name' => 'admin', 'ip' => '10.0.0.2');
}
function alias_addrs() {
	foreach (config_get_path('aliases/alias', array()) as $a) {
		if ($a['name'] === 'FLOWGUARD_BLOCKLIST') {
			return preg_split('/\s+/', trim($a['address']), -1, PREG_SPLIT_NO_EMPTY);
		}
	}
	return null;
}
function ours() {
	$o = array();
	foreach (config_get_path('filter/rule', array()) as $i => $r) {
		if (isset($r['descr']) && strpos($r['descr'], 'FlowGuard block list') === 0) {
			$o[$i] = $r;
		}
	}
	return $o;
}
$NOW = 1700000000000;

/* ---- the address check -------------------------------------------------------------------------- */
fresh();
$pf = new Pf();
$pf->protected = array('8.8.4.4' => 'address of interface WAN_FPT', '1.1.1.1' => 'gateway WAN_GW');
$bl = new FlowGuardBlocklist($pf->env());
$chk = $bl->check(array('8.8.8.8', '8.8.8.8', '10.0.0.1', '192.168.1.1', '127.0.0.1', '169.254.1.1', '224.0.0.1', '100.64.0.9',
    '203.0.113.5', '0.0.0.0', '255.255.255.255', 'fd00::1', 'fe80::1', '::1', 'zzz', '8.8.8.8/32', '8.8.4.4', '1.1.1.1', ' 9.9.9.9 ', '', null, array('x'), '2001:4860:4860::8888'),
    array('9.9.9.9' => array()));
t_eq($chk['ok'], array('8.8.8.8', '2001:4860:4860::8888'), 'only public, unprotected, not-yet-blocked addresses pass (duplicates collapse)');
foreach (array('10.0.0.1', '192.168.1.1', '127.0.0.1', '169.254.1.1', '224.0.0.1', '100.64.0.9', '203.0.113.5', '0.0.0.0', '255.255.255.255', 'fd00::1', 'fe80::1', '::1') as $x) {
	t_ok(isset($chk['rejected'][$x]) && strpos($chk['rejected'][$x], 'not a public') === 0, "never blockable: $x");
}
t_ok(isset($chk['rejected']['zzz']) && !isset($chk['rejected']['8.8.8.8/32']), 'garbage is rejected; a /32 is just the address (collapses with the duplicate)');
t_eq($chk['rejected']['8.8.4.4'], 'protected: address of interface WAN_FPT', 'an interface address is protected');
t_eq($chk['rejected']['1.1.1.1'], 'protected: gateway WAN_GW', 'a gateway is protected');
t_eq($chk['rejected']['9.9.9.9'], 'already blocked', 'already blocked is reported');

/* ---- block: alias, rules, table, states, store, audit ------------------------------------------------- */
fresh();
$pf = new Pf();
$bl = new FlowGuardBlocklist($pf->env());
$w = store();
$res = $bl->block($w, array('8.8.8.8'), 'port scan', admin(), $NOW);
t_eq(array($res['error'], $res['saved'], $res['verified'], $res['applied']), array(null, true, true, array('8.8.8.8')), 'block succeeds and is verified in the pf table');
t_eq(alias_addrs(), array('8.8.8.8'), 'alias FLOWGUARD_BLOCKLIST holds the address');
$al = null;
foreach (config_get_path('aliases/alias') as $a) {
	if ($a['name'] === 'FLOWGUARD_BLOCKLIST') { $al = $a; }
}
t_eq($al['type'], 'host', 'alias is a host alias');
t_ok(strpos($al['detail'], 'FlowGuard 2023-11-14') === 0, 'alias detail says where the entry came from');
t_eq(count(config_get_path('aliases/alias')), 2, 'the administrator\'s own alias is untouched');
t_eq(config_get_path('aliases/alias')[0]['name'], 'MyServers', 'and keeps its position');
$rules = config_get_path('filter/rule');
t_eq(count($rules), 4, 'two rules added to the two existing ones');
t_eq(ours() === array() ? null : array_keys(ours()), array(0, 1), 'FlowGuard\'s rules are the first two (floating quick rules are evaluated before others)');
t_eq($rules[2]['descr'], 'Default allow LAN to any', 'administrator rules keep their order after ours');
t_eq($rules[3]['tracker'], '1700000001', 'and their trackers');
foreach (array(0, 1) as $i) {
	$r = $rules[$i];
	t_ok($r['type'] === 'block' && $r['floating'] === 'yes' && $r['quick'] === 'yes' && $r['direction'] === 'any' && $r['ipprotocol'] === 'inet46', "rule $i: floating quick block, any direction, IPv4+IPv6");
	t_eq($r['interface'], 'wan,lan,opt1', "rule $i: on every assigned interface");
}
t_eq(array($rules[0]['source'], $rules[0]['destination']), array(array('any' => true), array('address' => 'FLOWGUARD_BLOCKLIST')), 'rule 0 blocks traffic TO the alias');
t_eq(array($rules[1]['source'], $rules[1]['destination']), array(array('address' => 'FLOWGUARD_BLOCKLIST'), array('any' => true)), 'rule 1 blocks traffic FROM the alias');
t_ok($rules[0]['tracker'] !== $rules[1]['tracker'] && !in_array($rules[0]['tracker'], array('1700000000', '1700000001'), true) && !in_array($rules[1]['tracker'], array('1700000000', '1700000001'), true), 'tracker ids are unique and do not collide with existing rules');
t_eq(array(count($pf->writes), $pf->reloads), array(1, 1), 'one configuration write and one filter reload');
t_ok(strpos($pf->writes[0], 'FlowGuard: block 1') === 0, 'the revision history says what changed');
t_eq($pf->kills, array(array('-k', '8.8.8.8'), array('-k', '0.0.0.0/0', '-k', '8.8.8.8')), 'existing connections are ended, both directions');
t_eq($res['states_killed'], 1, 'result reports states ended');
$act = $w->activeBlocks();
t_eq(array_keys($act), array('8.8.8.8'), 'recorded as active');
t_eq(array($act['8.8.8.8']['reason'], $act['8.8.8.8']['blocked_by'], $act['8.8.8.8']['blocked_from']), array('port scan', 'admin', '10.0.0.2'), 'who, from where, why');
$aud = $w->all("SELECT action, destination_ip, firewall_result, actor, actor_ip, block_scope FROM audit_log");
t_eq($aud, array(array('action' => 'block', 'destination_ip' => '8.8.8.8', 'firewall_result' => 'success', 'actor' => 'admin', 'actor_ip' => '10.0.0.2', 'block_scope' => 'ip')), 'audit entry written');

/* second block: rules are not duplicated, first entry keeps its detail; IPv6 uses ::/0 */
$pf->kills = array();
$pf->time += 86400 * 3;
$res = $bl->block($w, array('1.2.3.4', '2001:4860:4860::8888', '10.1.1.1', '8.8.8.8'), 'more', admin(), $NOW + 1000);
t_eq($res['applied'], array('1.2.3.4', '2001:4860:4860::8888'), 'new public addresses applied');
t_eq(array_keys($res['rejected']), array('10.1.1.1', '8.8.8.8'), 'private and already-blocked reported, not applied');
t_eq(alias_addrs(), array('8.8.8.8', '1.2.3.4', '2001:4860:4860::8888'), 'alias keeps earlier entries and adds the new ones');
t_eq(count(ours()), 2, 'still exactly two FlowGuard rules');
t_eq(count(config_get_path('filter/rule')), 4, 'no duplicate rules');
$al = null;
foreach (config_get_path('aliases/alias') as $a) { if ($a['name'] === 'FLOWGUARD_BLOCKLIST') { $al = $a; } }
$d = explode('||', $al['detail']);
t_ok(count($d) === 3 && $d[0] === 'FlowGuard 2023-11-14' && $d[1] === 'FlowGuard 2023-11-17', 'each entry keeps its own detail');
t_ok(in_array(array('-k', '::/0', '-k', '2001:4860:4860::8888'), $pf->kills, true), 'IPv6 states are ended with ::/0');

/* nothing to do, nothing written */
$pf->writes = array();
$res = $bl->block($w, array('8.8.8.8'), 'x', admin(), $NOW);
t_ok($res['error'] === 'Nothing could be blocked.' && !$pf->writes, 'blocking an already blocked address writes nothing');
$res = $bl->block($w, array('10.0.0.9', '127.0.0.1'), 'x', admin(), $NOW);
t_ok($res['error'] !== null && !$pf->writes && count($res['rejected']) === 2, 'only private addresses: refused, nothing written');
$res = $bl->block($w, array(), 'x', admin(), $NOW);
t_eq($res['error'], 'No address was given.', 'empty request refused');
$many = array();
for ($i = 1; $i <= 51; $i++) { $many[] = "20.0.0.$i"; }
$res = $bl->block($w, $many, 'x', admin(), $NOW);
t_ok(strpos($res['error'], 'At most 50') === 0 && !$pf->writes, 'more than 50 addresses in one request refused');

/* ---- write failure restores the in-memory configuration ------------------------------------------------------- */
fresh();
$pf = new Pf();
$pf->writeResult = 'disk full';
$bl = new FlowGuardBlocklist($pf->env());
$w = store();
$before = $GLOBALS['FAKE']['config'];
$res = $bl->block($w, array('8.8.8.8'), 'x', admin(), $NOW);
t_ok(strpos($res['error'], 'could not save') !== false && strpos($res['error'], 'disk full') !== false && strpos($res['error'], 'Nothing was changed') !== false, 'a failed save is reported');
t_eq($GLOBALS['FAKE']['config'], $before, 'the configuration is exactly as before after a failed save');
t_eq(array($pf->reloads, $w->activeBlocks(), $pf->kills), array(0, array(), array()), 'no reload, no record, no connection killed');
t_eq($w->all("SELECT firewall_result FROM audit_log"), array(array('firewall_result' => 'failed')), 'the failure is audited');
/* from an empty configuration too (no aliases / no filter section at all) */
fresh(false);
$GLOBALS['FAKE']['config'] = array('installedpackages' => array('x' => 1));
$bl->block($w, array('8.8.8.8'), 'x', admin(), $NOW);
t_ok(config_get_path('aliases/alias', null) === null && config_get_path('filter/rule', null) === null && $GLOBALS['FAKE']['config']['installedpackages'] === array('x' => 1),
    'failed save on a configuration without aliases or rules leaves no alias or rule behind');

/* ---- things we refuse to guess about -------------------------------------------------------------------------- */
fresh();
$GLOBALS['FAKE']['config']['aliases']['alias'][] = array('name' => 'FLOWGUARD_BLOCKLIST', 'type' => 'network', 'address' => '10.0.0.0/8', 'descr' => 'someone else');
$pf = new Pf();
$bl = new FlowGuardBlocklist($pf->env());
$before = $GLOBALS['FAKE']['config'];
$res = $bl->block($w, array('8.8.8.8'), 'x', admin(), $NOW);
t_ok(strpos($res['error'], 'not a host alias') !== false, 'an alias with our name but another type is not touched');
t_eq(array($GLOBALS['FAKE']['config'], $pf->writes), array($before, array()), 'and nothing is written');
$res = $bl->emergencyDisable($w, admin(), $NOW);
t_ok(strpos($res['error'], 'not a host alias') !== false, 'Emergency Disable also leaves it alone');

fresh();
$pf = new Pf();
$bl = new FlowGuardBlocklist($pf->env());
$w = store();
$bl->block($w, array('8.8.8.8'), 'x', admin(), $NOW);
$cfg = $GLOBALS['FAKE']['config'];
$cfg['filter']['rule'][0]['disabled'] = '';
$GLOBALS['FAKE']['config'] = $cfg;
$pf->writes = array();
$res = $bl->block($w, array('1.2.3.4'), 'x', admin(), $NOW);
t_ok(strpos($res['error'], 'disabled') !== false && !$pf->writes && alias_addrs() === array('8.8.8.8'), 'rules disabled by the administrator: refuse and explain instead of pretending to block');
$st = $bl->status(array('8.8.8.8'));
t_ok($st['rules_disabled'] && count($st['problems']) >= 1, 'the Blocked page would show the disabled rules');

fresh();
$pf = new Pf();
$pf->ifaces = array();
$bl = new FlowGuardBlocklist($pf->env());
$res = $bl->block(store(), array('8.8.8.8'), 'x', admin(), $NOW);
t_ok(strpos($res['error'], 'No interfaces') !== false && !$pf->writes, 'no interfaces found: refuse');

/* a half pair left by manual editing is repaired, not duplicated */
fresh();
$pf = new Pf();
$bl = new FlowGuardBlocklist($pf->env());
$w = store();
$bl->block($w, array('8.8.8.8'), 'x', admin(), $NOW);
$cfg = $GLOBALS['FAKE']['config'];
array_splice($cfg['filter']['rule'], 1, 1);
$GLOBALS['FAKE']['config'] = $cfg;
t_eq(count(ours()), 1, '(setup: one of our two rules was deleted by hand)');
$bl->block($w, array('1.2.3.4'), 'x', admin(), $NOW);
t_eq(count(ours()), 2, 'the pair is complete again');
t_eq(count(config_get_path('filter/rule')), 4, 'with no stray extra rule');

/* ---- slow reload, missing pfctl ---------------------------------------------------------------------------------- */
fresh();
$pf = new Pf();
$pf->delay = 25;
$bl = new FlowGuardBlocklist($pf->env());
$w = store();
$t0 = $pf->time;
$res = $bl->block($w, array('8.8.8.8'), 'x', admin(), $NOW);
t_eq(array($res['saved'], $res['verified'], $res['states_killed'], $res['error']), array(true, false, 0, null), 'reload slower than 10 s: saved, NOT verified, nothing killed');
t_ok($pf->time - $t0 <= 11.5, 'the wait is bounded (about 10 s)');
t_eq(array_keys($w->activeBlocks()), array('8.8.8.8'), 'still recorded (the configuration did change)');
t_eq($w->all("SELECT firewall_result FROM audit_log"), array(array('firewall_result' => 'verify_failed')), 'audit says verify_failed, not success');
t_eq($pf->kills, array(), 'no pfctl -k before the block is confirmed in the table');
$pf->time += 30;
$st = $bl->status(array('8.8.8.8'));
t_eq($st['problems'], array(), 'later the status shows the firewall matches the record');

fresh();
$pf = new Pf();
$pf->pfctlMissing = true;
$bl = new FlowGuardBlocklist($pf->env());
$res = $bl->block(store(), array('8.8.8.8'), 'x', admin(), $NOW);
t_ok($res['saved'] && !$res['verified'], 'pfctl unavailable: saved but never claims it is verified');

/* ---- unblock --------------------------------------------------------------------------------------------------------- */
fresh();
$pf = new Pf();
$bl = new FlowGuardBlocklist($pf->env());
$w = store();
$bl->block($w, array('8.8.8.8', '1.2.3.4', '9.9.9.9'), 'x', admin(), $NOW);
$pf->kills = array();
$res = $bl->unblock($w, array('1.2.3.4', '5.5.5.5', 'junk'), admin(), $NOW + 5000, 'false positive');
t_eq(array($res['error'], $res['verified'], $res['applied']), array(null, true, array('1.2.3.4')), 'unblock one address, verified gone from the pf table');
t_eq(array_keys($res['rejected']), array('5.5.5.5', 'junk'), 'addresses not on the list are reported, not an error');
t_eq(alias_addrs(), array('8.8.8.8', '9.9.9.9'), 'the others stay blocked');
t_eq(count(ours()), 2, 'rules stay while anything is blocked');
t_eq($pf->table, array('8.8.8.8', '9.9.9.9'), 'live table matches');
t_eq(array_keys($w->activeBlocks()), array('8.8.8.8', '9.9.9.9'), 'record updated');
$h = $w->blockHistory(5);
t_eq(array($h[0]['ip'], $h[0]['removed_by'], $h[0]['removal_reason']), array('1.2.3.4', 'admin', 'false positive'), 'history records who and why');
t_eq($pf->kills, array(), 'unblocking kills nothing');
$res = $bl->unblock($w, array('8.8.8.8', '9.9.9.9'), admin(), $NOW, 'all clear');
t_eq(array(alias_addrs(), $pf->table, $w->activeBlocks()), array(array(), array(), array()), 'unblocking everything empties alias, table and record');
t_eq(count(ours()), 2, 'the (now idle) rules remain until Emergency Disable');
$pf->writes = array();
$res = $bl->unblock($w, array('8.8.8.8'), admin(), $NOW, 'x');
t_ok($res['error'] === 'Nothing to unblock.' && !$pf->writes, 'unblocking something not blocked writes nothing');
t_eq($w->all("SELECT action, firewall_result FROM audit_log WHERE action='unblock'"), array(array('action' => 'unblock', 'firewall_result' => 'success'), array('action' => 'unblock', 'firewall_result' => 'success'), array('action' => 'unblock', 'firewall_result' => 'success')), 'every unblock audited');

/* ---- Emergency Disable ------------------------------------------------------------------------------------------------- */
fresh();
$pf = new Pf();
$bl = new FlowGuardBlocklist($pf->env());
$w = store();
$adminBefore = $GLOBALS['FAKE']['config'];
$bl->block($w, array('8.8.8.8', '1.2.3.4'), 'x', admin(), $NOW);
$res = $bl->emergencyDisable($w, admin(), $NOW + 9000);
t_eq(array($res['error'], $res['saved'], $res['verified'], $res['applied']), array(null, true, true, array('1.2.3.4', '8.8.8.8')), 'Emergency Disable succeeds and is verified (table gone)');
t_eq(ours(), array(), 'both FlowGuard rules removed');
t_eq(alias_addrs(), array(), 'alias emptied');
t_eq($pf->table, null, 'live table gone');
$cfgNow = $GLOBALS['FAKE']['config'];
t_eq($cfgNow['filter'], $adminBefore['filter'], 'the administrator\'s rules are exactly as before (same order, same trackers)');
t_eq($cfgNow['aliases']['alias'][0], $adminBefore['aliases']['alias'][0], 'the administrator\'s alias is untouched');
t_eq($w->activeBlocks(), array(), 'every block marked removed');
t_eq(count($w->blockHistory(10)), 2, 'history kept');
t_eq($w->all("SELECT COUNT(*) AS n FROM audit_log WHERE action='emergency_disable'")[0]['n'], 2, 'audited per address');
$w2 = store();
$res = $bl->emergencyDisable($w2, admin(), $NOW);
t_ok($res['error'] === null && $res['applied'] === array(), 'Emergency Disable with nothing blocked is harmless');
t_eq($w2->all("SELECT action FROM audit_log"), array(array('action' => 'emergency_disable')), 'and still audited');
/* block again afterwards works */
$res = $bl->block($w, array('8.8.8.8'), 'again', admin(), $NOW);
t_ok($res['error'] === null && count(ours()) === 2, 'blocking works again after Emergency Disable');
/* failed save during Emergency Disable restores everything */
$pf->writeResult = 'locked';
$before = $GLOBALS['FAKE']['config'];
$res = $bl->emergencyDisable($w, admin(), $NOW);
t_ok($res['error'] !== null && $GLOBALS['FAKE']['config'] === $before, 'failed save in Emergency Disable restores the configuration');

/* ---- re-apply and status --------------------------------------------------------------------------------------------------- */
fresh();
$pf = new Pf();
$bl = new FlowGuardBlocklist($pf->env());
$w = store();
$bl->block($w, array('8.8.8.8', '1.2.3.4'), 'x', admin(), $NOW);
$st = $bl->status(array_keys($w->activeBlocks()));
t_eq(array($st['problems'], $st['rules_found'], $st['alias_ok']), array(array(), 2, true), 'status: consistent');
/* simulate restoring an older configuration backup: alias and rules gone, record remains */
$cfg = $GLOBALS['FAKE']['config'];
$cfg['aliases']['alias'] = array($cfg['aliases']['alias'][0]);
$cfg['filter']['rule'] = array_slice($cfg['filter']['rule'], 2);
$GLOBALS['FAKE']['config'] = $cfg;
$pf->applyNow();
$st = $bl->status(array_keys($w->activeBlocks()));
t_ok(count($st['problems']) >= 2 && strpos(implode(' ', $st['problems']), 'Re-apply') !== false, 'status explains that a restored configuration lost the block list');
$res = $bl->resync($w, admin(), $NOW);
t_eq(array($res['error'], $res['verified'], $res['applied']), array(null, true, array_keys($w->activeBlocks())), 'Re-apply writes the record back to the firewall');
t_eq(array(count(ours()), count(alias_addrs())), array(2, 2), 'alias and rules are back');
$st = $bl->status(array_keys($w->activeBlocks()));
t_eq($st['problems'], array(), 'status consistent again');
/* an address added by hand in the alias is flagged, not silently removed */
$cfg = $GLOBALS['FAKE']['config'];
foreach ($cfg['aliases']['alias'] as $i => $a) {
	if ($a['name'] === 'FLOWGUARD_BLOCKLIST') { $cfg['aliases']['alias'][$i]['address'] .= ' 7.7.7.7'; }
}
$GLOBALS['FAKE']['config'] = $cfg;
$st = $bl->status(array_keys($w->activeBlocks()));
t_eq($st['only_in_firewall'], array('7.7.7.7'), 'a hand-added address is reported');

/* ---- serialisation ----------------------------------------------------------------------------------------------------------- */
fresh();
$pf = new Pf();
$bl = new FlowGuardBlocklist($pf->env());
$w = store();
$held = fopen(FLOWGUARD_FIREWALL_LOCK, 'c');
flock($held, LOCK_EX);
$t0 = $pf->time;
$res = $bl->block($w, array('8.8.8.8'), 'x', admin(), $NOW);
t_ok(strpos($res['error'], 'Another firewall change') === 0 && !$pf->writes && $pf->time - $t0 >= 14, 'a concurrent change makes the second wait (about 15 s) and then refuse, writing nothing');
flock($held, LOCK_UN);
fclose($held);
$res = $bl->block($w, array('8.8.8.8'), 'x', admin(), $NOW);
t_eq($res['error'], null, 'works once the lock is free');
t_eq(decoct(fileperms(FLOWGUARD_FIREWALL_LOCK) & 0777), '600', 'lock file is 0600');

/* ---- limit of 2000 -------------------------------------------------------------------------------------------------------------- */
fresh();
$pf = new Pf();
$bl = new FlowGuardBlocklist($pf->env());
$w = store();
$w->raw()->exec('BEGIN');
for ($i = 0; $i < 2000; $i++) {
	$w->addBlock('30.' . intdiv($i, 250) . '.' . ($i % 250) . '.1', 'bulk', 'admin', '', $NOW);
}
$w->raw()->exec('COMMIT');
$res = $bl->block($w, array('8.8.8.8'), 'x', admin(), $NOW);
t_ok(strpos($res['error'], '2000') !== false && !$pf->writes, 'the list is limited to 2000 addresses');

/* ---- constructor ------------------------------------------------------------------------------------------------------------------ */
try {
	new FlowGuardBlocklist(array('get' => 'config_get_path'));
	t_ok(false, 'incomplete environment refused');
} catch (InvalidArgumentException $e) {
	t_ok(true, 'incomplete environment refused');
}


/* ---- networks (CIDR) ----------------------------------------------------------------------------------------------------------- */
function net_alias() {
	foreach (config_get_path('aliases/alias', array()) as $a) {
		if ($a['name'] === 'FLOWGUARD_BLOCKNETS') {
			return $a;
		}
	}
	return null;
}
fresh();
$pf = new Pf();
$pf->protected = array('8.8.4.4' => 'address of interface WAN_FPT', '2001:4860:4860::8844' => 'gateway');
$bl = new FlowGuardBlocklist($pf->env());
$chk = $bl->check(array('8.8.8.0/24', '8.8.8.5/24', '10.0.0.0/16', '8.0.0.0/8', '0.0.0.0/0', '100.64.0.0/16', '100.127.0.0/16', '172.16.0.0/16',
    '172.15.0.0/16', '172.32.0.0/16', '100.128.0.0/16', '8.8.4.0/24', '2001:4860:4860::/48', '2001:4860:4860::/47', '2001:db8::/48', 'fd00::/48', 'fe80::/64',
    '1.2.3.4/32', '1.2.3.4/33', '203.0.113.0/24', '127.0.0.0/16', '224.0.0.0/16', '169.254.0.0/16', '198.18.0.0/16', '192.0.0.0/16', '8.8.8.0/24',
    '2a00:1450::/32', '2a00:1450:4000::/48', 'x/24', '8.8.8.0/', '8.8.8.0/024', '12.0.0.0/16'),
    array());
t_eq($chk['ok'], array('8.8.8.0/24', '172.15.0.0/16', '172.32.0.0/16', '100.128.0.0/16', '1.2.3.4', '2a00:1450:4000::/48', '12.0.0.0/16'),
    'only entirely public, large-enough, unprotected networks pass (a /32 is an address; duplicates collapse)');
t_ok(strpos($chk['rejected']['8.8.8.5/24'], 'did you mean 8.8.8.0/24') !== false, 'host bits set: suggests the network address');
foreach (array('10.0.0.0/16', '100.64.0.0/16', '100.127.0.0/16', '172.16.0.0/16', '2001:db8::/48', 'fd00::/48', 'fe80::/64', '203.0.113.0/24', '127.0.0.0/16',
    '224.0.0.0/16', '169.254.0.0/16', '198.18.0.0/16', '192.0.0.0/16') as $x) {
	t_ok(isset($chk['rejected'][$x]) && strpos($chk['rejected'][$x], 'not entirely public') === 0, "network never blockable: $x");
}
foreach (array('8.0.0.0/8', '0.0.0.0/0', '2001:4860:4860::/47', '2a00:1450::/32') as $x) {
	t_ok(isset($chk['rejected'][$x]) && strpos($chk['rejected'][$x], 'too large') === 0, "too large: $x");
}
t_ok(strpos($chk['rejected']['8.8.4.0/24'], 'protected') === 0 && strpos($chk['rejected']['2001:4860:4860::/48'], 'protected') === 0, 'a network containing a protected address (IPv4 or IPv6) is refused');
foreach (array('1.2.3.4/33', 'x/24', '8.8.8.0/', '8.8.8.0/024') as $x) {
	t_ok(isset($chk['rejected'][$x]) && strpos($chk['rejected'][$x], 'not a valid') === 0, "invalid: $x");
}
t_ok(FlowGuardNet::networkIsPublic(inet_pton('8.8.8.0'), 24) && !FlowGuardNet::networkIsPublic(inet_pton('8.8.8.1'), 24) && !FlowGuardNet::networkIsPublic(inet_pton('8.8.8.0'), 33), 'networkIsPublic needs a real network address');
t_ok(FlowGuardNet::overlaps(inet_pton('10.0.0.0'), 8, inet_pton('10.1.0.0'), 16) && !FlowGuardNet::overlaps(inet_pton('10.0.0.0'), 8, inet_pton('11.0.0.0'), 8) && !FlowGuardNet::overlaps(inet_pton('10.0.0.0'), 8, inet_pton('::'), 8), 'overlaps: nested yes, disjoint no, different families no');
t_eq(FlowGuardNet::text(FlowGuardNet::lastAddress(inet_pton('8.8.8.0'), 24)), '8.8.8.255', 'lastAddress');

/* block / unblock a network end to end */
fresh();
$pf = new Pf();
$pf->protected = array('8.9.0.1' => 'x');
$bl = new FlowGuardBlocklist($pf->env());
$w = store();
$res = $bl->block($w, array('8.8.8.0/24', '9.9.9.9'), 'scanner range', admin(), $NOW);
t_eq(array($res['error'], $res['saved'], $res['verified'], $res['applied']), array(null, true, true, array('8.8.8.0/24', '9.9.9.9')), 'a network and an address are blocked together');
$na = net_alias();
t_eq(array($na['type'], $na['address']), array('network', '8.8.8.0/24'), 'network alias FLOWGUARD_BLOCKNETS (type network) holds the network');
t_eq(alias_addrs(), array('9.9.9.9'), 'the host alias holds only the address');
t_eq(count(ours()), 4, 'two rule pairs: one per alias');
t_eq($pf->netTable, array('8.8.8.0/24'), 'live network table');
t_ok(in_array(array('-k', '8.8.8.0/24'), $pf->kills, true) && in_array(array('-k', '0.0.0.0/0', '-k', '8.8.8.0/24'), $pf->kills, true), 'existing connections to the network are ended (both directions)');
$act = $w->activeBlocks();
t_ok(isset($act['8.8.8.0/24']) && isset($act['9.9.9.9']), 'both recorded');
t_eq($w->all("SELECT block_scope FROM audit_log WHERE destination_ip = '8.8.8.0/24'"), array(array('block_scope' => 'network')), 'audit says scope network');
$res = $bl->block($w, array('8.8.8.0/24', '8.8.8.7', '8.8.8.0/25', '8.8.0.0/16'), 'x', admin(), $NOW);
t_eq($res['rejected'], array('8.8.8.0/24' => 'already blocked', '8.8.8.7' => 'already covered by the blocked network 8.8.8.0/24',
    '8.8.8.0/25' => 'already covered by the blocked network 8.8.8.0/24'), 'already blocked, or covered by a blocked network, is not added again');
t_eq($res['applied'], array('8.8.0.0/16'), 'a larger network that contains a smaller one is allowed');
$st = $bl->status(array_keys($w->activeBlocks()));
t_eq(array($st['problems'], $st['rules_found'], $st['rules_expected']), array(array(), 4, 4), 'status consistent with networks');
$res = $bl->unblock($w, array('8.8.8.0/24', '8.8.0.0/16'), admin(), $NOW, 'done');
t_eq(array($res['error'], $res['verified'], $res['applied']), array(null, true, array('8.8.8.0/24', '8.8.0.0/16')), 'networks are unblocked');
t_eq(array($pf->netTable, alias_addrs(), array_keys($w->activeBlocks())), array(array(), array('9.9.9.9'), array('9.9.9.9')), 'only the address remains');
/* Emergency Disable removes both pairs and empties both aliases */
$bl->block($w, array('12.0.0.0/16'), 'x', admin(), $NOW);
$res = $bl->emergencyDisable($w, admin(), $NOW);
t_ok($res['error'] === null && ours() === array() && alias_addrs() === array() && net_alias()['address'] === '' && $w->activeBlocks() === array(), 'Emergency Disable clears the network list and all four rules');
/* the admin's own alias with our network alias name and a wrong type is not touched */
fresh();
$GLOBALS['FAKE']['config']['aliases']['alias'][] = array('name' => 'FLOWGUARD_BLOCKNETS', 'type' => 'host', 'address' => '1.1.1.1', 'descr' => 'mine');
$pf = new Pf();
$bl = new FlowGuardBlocklist($pf->env());
$w = store();
$before = $GLOBALS['FAKE']['config'];
$res = $bl->block($w, array('12.0.0.0/16'), 'x', admin(), $NOW);
t_ok(strpos((string)$res['error'], 'is not a network alias') !== false && $GLOBALS['FAKE']['config'] === $before && !$pf->writes, 'a foreign FLOWGUARD_BLOCKNETS alias of the wrong type stops the operation, nothing changes');
/* at most 200 networks */
fresh();
$pf = new Pf();
$bl = new FlowGuardBlocklist($pf->env());
$w = store();
$w->raw()->exec('BEGIN');
for ($i = 0; $i < 200; $i++) {
	$w->addBlock('40.' . $i . '.0.0/16', 'bulk', 'admin', '', $NOW);
}
$w->raw()->exec('COMMIT');
$res = $bl->block($w, array('41.0.0.0/16'), 'x', admin(), $NOW);
t_ok(strpos((string)$res['error'], '200 networks') !== false && !$pf->writes, 'at most 200 networks');
$res = $bl->block($w, array('8.8.8.8'), 'x', admin(), $NOW);
t_eq($res['error'], null, 'single addresses are still allowed at the network limit');

/* ---- temporary blocks -------------------------------------------------------------------------------------------------------------- */
fresh();
$pf = new Pf();
$bl = new FlowGuardBlocklist($pf->env());
$w = store();
$res = $bl->block($w, array('8.8.8.8'), 'x', admin(), $NOW, $NOW - 1);
t_ok($res['error'] !== null && !$pf->writes, 'an expiry in the past is refused');
$res = $bl->block($w, array('8.8.8.8'), 'x', admin(), $NOW, $NOW + 366 * 86400000);
t_ok($res['error'] !== null && !$pf->writes, 'an expiry more than 365 days away is refused');
$res = $bl->block($w, array('8.8.8.8', '12.0.0.0/16'), 'x', admin(), $NOW, $NOW + 3600000);
t_eq($res['error'], null, 'a temporary block works');
$res = $bl->block($w, array('9.9.9.9'), 'forever', admin(), $NOW);
$act = $w->activeBlocks();
t_eq(array((int)$act['8.8.8.8']['expires_at_ms'], (int)$act['12.0.0.0/16']['expires_at_ms'], $act['9.9.9.9']['expires_at_ms']), array($NOW + 3600000, $NOW + 3600000, null), 'expiry stored; permanent blocks have none');
t_eq($w->expiredBlocks($NOW + 3599999), array(), 'not expired yet');
t_eq($w->expiredBlocks($NOW + 3600000), array('12.0.0.0/16', '8.8.8.8'), 'expired entries are listed (never the permanent one)');
t_eq($w->all("SELECT expires_at_ms FROM audit_log WHERE destination_ip = '8.8.8.8'"), array(array('expires_at_ms' => $NOW + 3600000)), 'audit records the expiry');
$res = $bl->unblock($w, $w->expiredBlocks($NOW + 3600001), array('name' => 'FlowGuard (expiry)', 'ip' => ''), $NOW + 3600001, 'Expired');
t_eq(array($res['error'], $res['verified'], array_keys($w->activeBlocks())), array(null, true, array('9.9.9.9')), 'expiry unblocks through the same module');
t_eq($w->blockHistory(5)[0]['removed_by'], 'FlowGuard (expiry)', 'history shows the expiry as the actor');

/* ---- impact preview -------------------------------------------------------------------------------------------------------------------- */
$w = store();
$now = 1700000000;
$h = $now - ($now % 3600);
$ins = $w->raw()->prepare("INSERT INTO hourly_flow_aggregates (hour_ts, source_ip, destination_ip, protocol, destination_port, flow_count, sum_bytes_sent, sum_bytes_received, first_seen_ms, last_seen_ms) VALUES (:h,:s,:d,6,443,:f,:bs,:br,:fs,:ls)");
foreach (array(array('10.0.0.5', '8.8.8.8', 3, 100, 200), array('10.0.0.6', '8.8.8.8', 2, 10, 20), array('10.0.0.5', '8.8.8.9', 4, 1000, 2000), array('10.0.0.5', '9.9.9.9', 1, 5, 5)) as $r) {
	foreach (array('h' => $h, 's' => $r[0], 'd' => $r[1], 'f' => $r[2], 'bs' => $r[3], 'br' => $r[4], 'fs' => 1, 'ls' => $now * 1000) as $k => $v) {
		$ins->bindValue(':' . $k, $v);
	}
	$ins->execute();
}
$imp = $w->impact(array('8.8.8.8', '8.8.8.0/24', '7.7.7.7', '9.9.9.0/24'), $now - 86400);
t_eq($imp['8.8.8.8'], array('hosts' => 2, 'flows' => 5, 'sent' => 110, 'recv' => 220, 'last_ms' => $now * 1000, 'addresses' => 1), 'impact of one address');
t_eq(array($imp['8.8.8.0/24']['hosts'], $imp['8.8.8.0/24']['flows'], $imp['8.8.8.0/24']['sent'], $imp['8.8.8.0/24']['addresses']), array(2, 9, 1110, 2), 'impact of a network (two addresses, two hosts)');
t_eq(array($imp['7.7.7.7']['flows'], $imp['7.7.7.7']['last_ms'], $imp['7.7.7.7']['addresses']), array(0, null, 0), 'no traffic: zeros');
t_eq($imp['9.9.9.0/24']['flows'], 1, 'impact of a second network');

/* ---- the real environment (glue in flowguard.inc) against the fake pfSense -------------------------------------------------------- */
$F = &$GLOBALS['FAKE'];
$F['config'] = array('system' => array('dnsserver' => array('9.9.9.10', '2620:fe::fe')));
$F['ifdescr'] = array('wan' => 'WAN_FPT', 'lan' => 'LAN', 'opt1' => 'WAN_VIETTEL');
$F['ifinfo'] = array(
    'lan' => array('real' => 're0', 'ipv4' => '192.168.50.254', 'subnet4' => '24'),
    'wan' => array('real' => 'igb1', 'ipv4' => '8.8.4.4', 'subnet4' => '24', 'ipv6' => '2001:db8::2', 'subnet6' => '64'),
    'opt1' => array('real' => 'igb0', 'ipv4' => '100.100.0.216', 'subnet4' => '22'));
$F['gateways'] = array('WAN_FPT_DHCP' => array('gateway' => '1.0.0.1', 'monitor' => '1.1.1.1'), 'VPN' => 'not an array',
    'DYN' => array('gateway' => 'dynamic', 'monitor' => '8.8.8.9'));
$_SERVER['REMOTE_ADDR'] = '5.6.7.8';
$prot = flowguard_protected_addresses();
foreach (array('8.8.4.4' => 'interface WAN_FPT', '192.168.50.254' => 'interface LAN', '1.0.0.1' => 'gateway WAN_FPT_DHCP', '1.1.1.1' => 'monitor address',
    '8.8.8.9' => 'monitor address', '9.9.9.10' => 'DNS server', '2620:fe::fe' => 'DNS server', '5.6.7.8' => 'your own address',
    '2001:db8::2' => 'interface WAN_FPT') as $ip => $why) {
	t_ok(isset($prot[$ip]) && strpos($prot[$ip], explode(' ', $why)[0]) !== false, "protected: $ip ($why)");
}
t_ok(!isset($prot['dynamic']) && !isset($prot['']), 'non-address gateway values are ignored');
$env = flowguard_blocklist_env();
$bl = new FlowGuardBlocklist($env);
$chk = $bl->check(array('8.8.4.4', '1.1.1.1', '5.6.7.8', '9.9.9.10', '8.8.8.8'));
t_eq($chk['ok'], array('8.8.8.8'), 'the real protected list stops the firewall\'s own, gateway, DNS and admin addresses');
t_eq(call_user_func($env['interfaces']), array('wan', 'lan', 'opt1'), 'rules go on the configured interfaces');
t_eq(call_user_func($env['lockfile']), FLOWGUARD_FIREWALL_LOCK, 'lock file path');
$F['write_fail'] = false;
t_eq(call_user_func($env['write'], 'test'), true, 'write_config success maps to true');
$F['write_fail'] = true;
t_ok(is_string(call_user_func($env['write'], 'test')), 'write_config failure maps to an error string');
$F['write_fail'] = false;
$r0 = $F['reloads'];
call_user_func($env['reload']);
t_eq($F['reloads'], $r0 + 1, 'reload calls filter_configure()');
call_user_func($env['set'], 'aliases/alias', array(array('name' => 'x')));
t_eq(call_user_func($env['get'], 'aliases/alias', null), array(array('name' => 'x')), 'config set/get round trip');
call_user_func($env['del'], 'aliases/alias');
t_eq(call_user_func($env['get'], 'aliases/alias', 'gone'), 'gone', 'config delete');
$out = call_user_func($env['pfctl'], array('-t', "a b; echo INJECTED", '-T', 'show'));
t_eq($out, array(0, "-t a b; echo INJECTED -T show"), 'pfctl arguments are shell-escaped (echo shows them verbatim, nothing is executed)');
$a = flowguard_admin_actor();
$_SESSION = array('Username' => 'alice');
t_eq(flowguard_admin_actor(), array('name' => 'alice', 'ip' => '5.6.7.8'), 'actor taken from the session and the request');
unset($_SESSION['Username']);
t_eq(flowguard_admin_actor()['name'], 'unknown', 'no session user: "unknown"');

t_finish('firewall');
